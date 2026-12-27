"""Parse Huawei VRP 'display interface description' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import (
    columns,
    insert,
    interface_rows,
    port_name,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_interface_description import (
        DisplayInterfaceDescriptionResultWithNulls,
    )


class InterfaceDescription(TypedDict, total=False):
    """Physical and protocol states with optional description."""

    phy: str
    protocol: str
    description: str


class DisplayInterfaceDescriptionResult(TypedDict):
    """Interface descriptions by name."""

    interfaces: dict[InterfaceName, InterfaceDescription]


@register(OS.HUAWEI_VRP, "display interface description")
class DisplayInterfaceDescriptionParser(
    BaseParser[
        DisplayInterfaceDescriptionResult, "DisplayInterfaceDescriptionResultWithNulls"
    ]
):
    """Parse 'display interface description'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> DisplayInterfaceDescriptionResult:
        """Read the reported interface description data."""
        interfaces: dict[str, InterfaceDescription] = {}
        heading, rows = interface_rows(output, "Interface PHY Protocol Description")
        for line in rows:
            parts = columns(line, heading)
            if not any(parts[1:3]) or any(" " in value for value in parts[:3]):
                parts = line.split(None, 3)
            if len(parts) < 3 or not any(parts[1:]):
                raise ValueError(f"Invalid interface description: {line}")
            name = port_name(parts[0], line)
            entry = InterfaceDescription()
            if populated(parts[1]):
                entry["phy"] = parts[1]
            if populated(parts[2]):
                entry["protocol"] = parts[2]
            if len(parts) == 4 and populated(parts[3]):
                entry["description"] = parts[3]
            insert(interfaces, name, entry, line)
        return {"interfaces": interfaces}
