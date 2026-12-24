"""Parse IOS-XE trunk state and the three VLAN membership tables."""

import re
from typing import TYPE_CHECKING, ClassVar, Literal, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_trunk import (
        ShowInterfacesTrunkResultWithNulls,
    )


class Trunk(TypedDict):
    """Port configuration with optional, independently wrapped VLAN tables."""

    mode: str
    encapsulation: str
    status: str
    native_vlan: int
    allowed_vlans: NotRequired[list[str]]
    active_vlans: NotRequired[list[str]]
    forwarding_vlans: NotRequired[list[str]]


class ShowInterfacesTrunkResult(TypedDict):
    """Trunks by local interface."""

    interfaces: dict[InterfaceName, Trunk]


_Column = Literal["allowed_vlans", "active_vlans", "forwarding_vlans"]
_HEADERS: dict[str, _Column] = {
    "Vlans allowed on trunk": "allowed_vlans",
    "Vlans allowed and active in management domain": "active_vlans",
    "Vlans in spanning tree forwarding state and not pruned": "forwarding_vlans",
}


def _vlans(lines: list[str], ports: dict[str, Trunk]) -> None:
    column = None
    current = None
    for line in lines:
        if line.startswith("Port ") and len(line.split()) > 1:
            column = _HEADERS.get(line.split(None, 1)[1].strip())
            current = None
            continue
        if not column or not line.strip():
            continue
        values = line.strip()
        if not line[0].isspace():
            port, _, values = values.partition(" ")
            values = values.strip()
            current = ports.get(canonical_interface_name(port, os=OS.CISCO_IOSXE))
        if current is not None:
            if column not in current:
                current[column] = []
            current[column].extend(
                v.strip()
                for v in values.split(",")
                if v.strip() and v.strip() != "none"
            )


@register(OS.CISCO_IOSXE, rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) trunk")
@register(OS.CISCO_IOSXE, "show interfaces trunk")
class ShowInterfacesTrunkParser(
    BaseParser[ShowInterfacesTrunkResult, "ShowInterfacesTrunkResultWithNulls"]
):
    """Parse the summary once, then associate VLAN ranges by port."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesTrunkResult:
        """Keep IOS VLAN ranges compact, including the all-VLAN range."""
        ports: dict[str, Trunk] = {}
        for line in output.splitlines():
            if match := re.fullmatch(
                r"(\S+)\s+(\S+)\s+(\S+)\s+(.+?)\s+(\d+)", line.strip()
            ):
                port, mode, encap, status, native = match.groups()
                ports[canonical_interface_name(port, os=OS.CISCO_IOSXE)] = Trunk(
                    mode=mode,
                    encapsulation=encap,
                    status=status,
                    native_vlan=int(native),
                )
        if not ports:
            msg = "No trunk summary rows"
            raise ValueError(msg)
        _vlans(output.splitlines(), ports)
        return {"interfaces": ports}
