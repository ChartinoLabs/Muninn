"""Parse Extreme EXOS 'show ports description' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import (
    PORT,
    heading,
    insert,
    lines,
    port,
    table,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_ports_description import (
        ShowPortsDescriptionResultWithNulls,
    )


class PortDescription(TypedDict, total=False):
    """Display and description strings for a port."""

    display_string: str
    description_string: str


class ShowPortsDescriptionResult(TypedDict):
    """Descriptions by port number."""

    ports: dict[InterfaceName, PortDescription]


@register(OS.EXTREME_EXOS, "show ports description")
class ShowPortsDescriptionParser(
    BaseParser[ShowPortsDescriptionResult, "ShowPortsDescriptionResultWithNulls"]
):
    """Parse 'show ports description'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowPortsDescriptionResult:
        """Parse the output of 'show ports description'."""
        rows = lines(output)
        data, tail = table(
            heading(rows, "Port Display String Description String"), r"=+\s+=+\s+=+"
        )
        if tail:
            raise ValueError(f"Unexpected description footer: {tail[0]}")
        display = rows[0].index("Display")
        description = rows[0].index("Description")
        ports: dict[str, PortDescription] = {}
        for row in data:
            name = row[:display].strip()
            if not re.fullmatch(PORT, name):
                raise ValueError(f"Invalid port: {row}")
            entry = PortDescription()
            if populated(value := row[display:description].strip()):
                entry["display_string"] = value
            if populated(value := row[description:].strip()):
                entry["description_string"] = value
            insert(ports, port(name), entry, row)
        return {"ports": ports}
