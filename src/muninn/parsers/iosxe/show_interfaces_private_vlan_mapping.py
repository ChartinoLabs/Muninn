"""Parse IOS-XE 'show interfaces private-vlan mapping' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import reported, table_rows
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_private_vlan_mapping import (
        ShowInterfacesPrivateVlanMappingResultWithNulls,
    )


_ROW = re.compile(rf"({INTERFACE_NAME})\s+(\d+)(?:\s+(\S+))?")


class SecondaryVlan(TypedDict):
    """VLAN type on this interface."""

    type: NotRequired[str]


class ShowInterfacesPrivateVlanMappingResult(TypedDict):
    """Parsed 'show interfaces private-vlan mapping' output."""

    interfaces: dict[InterfaceName, dict[VlanId, SecondaryVlan]]


@register(OS.CISCO_IOSXE, "show interfaces private-vlan mapping")
class ShowInterfacesPrivateVlanMappingParser(
    BaseParser[
        ShowInterfacesPrivateVlanMappingResult,
        "ShowInterfacesPrivateVlanMappingResultWithNulls",
    ]
):
    """Parse 'show interfaces private-vlan mapping' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesPrivateVlanMappingResult:
        """Keep each secondary VLAN under its interface."""
        interfaces: dict[str, dict[str, SecondaryVlan]] = {}
        for match in table_rows(output, ("Interface Secondary VLAN Type",), _ROW):
            name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
            vlans = interfaces.setdefault(name, {})
            if match[2] in vlans:
                raise ValueError(f"Duplicate secondary VLAN: {match[0]}")
            entry = SecondaryVlan()
            if match[3] and reported(match[3]):
                entry["type"] = match[3]
            vlans[match[2]] = entry
        if not interfaces:
            raise ValueError("No private VLAN mappings found")
        return {"interfaces": interfaces}
