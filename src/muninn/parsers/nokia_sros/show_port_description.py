"""Parser for 'show port description' on Nokia SR OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._tables import add_entry, reported, table_lines
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_port_description import (
        ShowPortDescriptionResultWithNulls,
    )


class PortDescription(TypedDict):
    """Port location from the heading and its description."""

    slot: NotRequired[str]
    satellite: NotRequired[str]
    port_cross_connect: NotRequired[str]
    description: NotRequired[str]


ShowPortDescriptionResult = dict[InterfaceName, PortDescription]

_LOCATION = re.compile(
    r"Port Descriptions on (Slot|Satellite|Port Cross Connect) (\S+)"
)
_PORT = re.compile(
    r"((?:esat-\d+|\d+|[A-Za-z])(?:/[a-zA-Z]*\d+)+|pxc-\d+\.\S+)(?:\s+(.+))?"
)


def _location(kind: str, identifier: str) -> PortDescription:
    if kind == "Slot":
        return {"slot": identifier}
    if kind == "Satellite":
        return {"satellite": identifier}
    return {"port_cross_connect": identifier}


@register(OS.NOKIA_SROS, "show port description")
class ShowPortDescriptionParser(
    BaseParser[ShowPortDescriptionResult, "ShowPortDescriptionResultWithNulls"]
):
    """Parse port descriptions across slots, satellites, and cross-connects."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowPortDescriptionResult:
        """Parse 'show port description' output."""
        ports: ShowPortDescriptionResult = {}
        location = None
        pending = None
        lines = table_lines(output, "Port Id Description")
        for line in lines:
            if pending is not None and line.startswith(" " * 15):
                if reported(line.strip()):
                    pending["description"] = line.strip()
                pending = None
                continue
            pending = None
            if heading := _LOCATION.fullmatch(line):
                location = _location(*heading.groups())
                continue
            match = _PORT.fullmatch(line)
            if not match or not location:
                raise ValueError(f"Invalid port description row: {line}")
            port, description = match.groups()
            entry = location.copy()
            if description is None:
                pending = entry
            elif reported(description):
                entry["description"] = description
            name = canonical_interface_name(port, os=OS.NOKIA_SROS)
            add_entry(ports, name, entry, line)
        if not ports:
            raise ValueError("No port descriptions found")
        return ports
