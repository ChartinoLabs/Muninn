"""Parse IOS-XE 'show interfaces description' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME_RE,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_description import (
        ShowInterfacesDescriptionResultWithNulls,
    )


class InterfaceDescription(TypedDict):
    """Interface state and optional description."""

    status: NotRequired[str]
    protocol: NotRequired[str]
    description: NotRequired[str]


_ROW = re.compile(r"\S+\s+((?>admin down|\S+))\s+(\S+)(?:\s+(.+))?")


class ShowInterfacesDescriptionResult(TypedDict):
    """Parsed interfaces description data."""

    interfaces: dict[InterfaceName, InterfaceDescription]


@register(
    OS.CISCO_IOS, rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) description"
)
@register(
    OS.CISCO_IOSXE, rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) description"
)
@register(OS.CISCO_IOSXE, "show interfaces description")
@register(OS.CISCO_IOS, "show interfaces description")
class ShowInterfacesDescriptionParser(
    BaseParser[
        ShowInterfacesDescriptionResult, "ShowInterfacesDescriptionResultWithNulls"
    ]
):
    """Parse 'show interfaces description'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesDescriptionResult:
        """Extract interfaces description data."""
        interfaces: dict[str, InterfaceDescription] = {}
        for line in output.splitlines():
            parts = line.split()
            if not parts or not INTERFACE_NAME_RE.fullmatch(parts[0]):
                continue
            name = canonical_interface_name(parts[0], os=OS.CISCO_IOSXE)
            match = _ROW.fullmatch(line.strip())
            if not match or name in interfaces:
                msg = f"Invalid interface description row: {line}"
                raise ValueError(msg)
            status, protocol, description = match.groups()
            entry = InterfaceDescription()
            if not is_placeholder(status):
                entry["status"] = status
            if not is_placeholder(protocol):
                entry["protocol"] = protocol
            if description and not is_placeholder(description):
                entry["description"] = description
            interfaces[name] = entry
        if not interfaces:
            msg = "No interface rows found"
            raise ValueError(msg)
        return {"interfaces": interfaces}
