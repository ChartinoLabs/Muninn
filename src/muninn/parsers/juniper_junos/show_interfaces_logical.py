"""Parse Junos show interfaces <interface> output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._interface_details import LogicalInterface, logical_interface
from ._interface_tables import blocks, insert, lines_for, number

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_interfaces_logical import (
        ShowInterfacesLogicalResultWithNulls,
    )


class Unit(LogicalInterface):
    """Packet counters and protocol details for a logical interface."""

    input_packets: NotRequired[int]
    output_packets: NotRequired[int]


class ShowInterfacesLogicalResult(TypedDict):
    """Standalone logical units without physical link headers."""

    logical_interfaces: dict[InterfaceName, Unit]


@register(
    OS.JUNIPER_JUNOS,
    r"show interfaces (?P<interface>[a-z][\w/:-]*\d\.\d+)",
    doc_template="show interfaces <interface>",
)
class ShowInterfacesLogicalParser(
    BaseParser[ShowInterfacesLogicalResult, "ShowInterfacesLogicalResultWithNulls"]
):
    """Parse show interfaces <interface> on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesLogicalResult:
        """Read the CLI output."""
        units: dict[str, Unit] = {}
        for block in blocks(
            lines_for(output, r"show interfaces \S+"), "Logical interface "
        ):
            if len(block) > 1 and block[1].startswith("(Index "):
                block[0] += " " + block.pop(1)
            interface, rows = logical_interface(block)
            unit = cast(Unit, interface)
            insert(units, unit["name"], unit, block[0])
            for line in rows:
                if not (m := re.fullmatch(r"(Input|Output) packets\s*:\s*(\S+)", line)):
                    raise ValueError(line)
                if populated(m[2]):
                    insert(
                        cast(dict[str, object], unit),
                        m[1].lower() + "_packets",
                        number(m[2], line),
                        line,
                    )
        if not units:
            raise ValueError("Missing logical interface")
        return {"logical_interfaces": units}
